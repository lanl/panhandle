---
name: Panhandle Documentation Maintenance
description: Keep Panhandle README files, CLI/config examples, changelog, and the shipped man page synchronized with implemented behavior
---

# Panhandle Documentation Maintenance

Use this skill whenever CLI options, config fields, output formats, defaults,
file locations, kernel requirements, or user-visible behavior change. All paths
are repository-relative.

## Sources of truth

Review the implementation and existing tests before editing prose:

- `panhandle/panhandle/src/input_configs.rs` defines CLI/config options,
  defaults, help text, and the `output` subcommand;
- `panhandle/panhandle/src/config.rs` and related modules define config
  merging and validation;
- `files/config.yaml` is the shipped configuration example;
- `files/panhandle.man` is the installed man page;
- `README.md`, `panhandle/README.md`, and `CHANGELOG.md` describe the project,
  development setup, limitations, and releases;
- `panhandle/panhandle/tests/config_integration.rs` exercises help, config
  parsing, and shipped examples.

## Synchronization workflow

1. Inspect the diff for changed flags, value names, defaults, semantics, output
   fields, file paths, and feature requirements.
2. Compare the CLI/help definitions with the corresponding sections of
   `files/panhandle.man`. Update options, arguments, subcommands, examples,
   exit status, and files as applicable.
3. Update `files/config.yaml` when a config field or example changes. Keep the
   examples valid for the parser tests.
4. Update both README files when setup, kernel requirements, limitations, or
   user-visible behavior change. Keep development commands working from a
   clean checkout without machine-specific paths.
5. Update `CHANGELOG.md` when the repository's release convention calls for an
   entry. Do not invent a released version or date.
6. Change the man-page header version/date only when its content changes and
   the target release is known. Otherwise leave release metadata to the release
   workflow.
7. Search for stale references to the old behavior in all documentation.

Never copy internal hostnames, usernames, absolute home paths, credentials, or
private deployment details into documentation.

## Validate

Run the checks that match the edit:

```bash
groff -man -Tutf8 -z files/panhandle.man
npx markdownlint "Agents.md" "README.md" "CHANGELOG.md" "panhandle/README.md" ".opencode/**/*.md"
yamllint -c .yamllint.yaml files/config.yaml
```

From `panhandle/`, run `cargo test --locked --test config_integration` after
CLI, config, help, or shipped-example changes. If the implementation changed,
also load `panhandle-build-test` and run the relevant Rust checks.

Do not use markdownlint `--fix` or other auto-fix modes unless the user asked
for formatting changes; review existing prose before accepting bulk edits.
