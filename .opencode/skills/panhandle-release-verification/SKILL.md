---
name: Panhandle Release Verification
description: Check Panhandle version, changelog, man-page metadata, SBOM, build, tests, and release-script readiness without publishing implicitly
---

# Panhandle Release Verification

Use this skill to assess release readiness or prepare a requested release. It
does not authorize creating tags, pushing branches, or publishing artifacts.
All paths are repository-relative.

## Inspect

1. Read `scripts/release` in full and preserve its safety checks.
2. Review `panhandle/Cargo.toml`, workspace crate versions,
   `panhandle/Cargo.lock`, `CHANGELOG.md`, and the header of
   `files/panhandle.man`.
3. Compare the changelog with commits since the latest public tag. Use only
   repository history and public upstream references.
4. Check the diff for generated artifacts, debug output, secrets, internal
   infrastructure, absolute home paths, and organization-specific content.
5. Confirm `panhandle-sbom.spdx` matches the final Cargo dependency graph.

Version, changelog, and man-page release metadata should agree. Do not create a
new version number, date, changelog section, or tag unless the user requested a
release and approved the proposed version.

## Validate

Start with a dry run when a version is supplied:

```bash
./scripts/release <version> --dry-run
```

The dry run must not replace the normal build, test, audit, or review steps.
Load `panhandle-build-test` and `panhandle-dependency-maintenance`, then run
the relevant locked tests, both Clippy targets when applicable, `cargo deny
check`, `cargo audit`, the release build, and documentation checks.

For loader, attach, blocking, or kernel-compatibility changes, note whether the
live `scripts/verify-functionality` suite has been run on a suitable host. Ask
before running it; it is privileged and is not part of normal CI.

## Release boundary

Before any mutating release action, report:

- proposed version and changelog state;
- files the release script will change;
- validation results and unresolved audit findings;
- whether the SBOM and man page are current;
- the exact commit, tag, and push actions that remain.

Only create commits, tags, or pushes after an explicit user request.
