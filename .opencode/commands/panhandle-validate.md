---
description: Validate current Panhandle changes with the appropriate locked Rust, eBPF, docs, and maintenance checks
agent: panhandle-dev
---

Load the `panhandle-build-test` skill, plus `panhandle-ebpf-change` or
`panhandle-docs-maintenance` when the change scope requires them.

Use `panhandle_change_scope` and `panhandle_validation_plan` if available.
Validate $ARGUMENTS when supplied; otherwise validate the current working tree.
Run non-mutating checks where possible, do not run privileged live eBPF tests
without explicit approval, and report each pass, failure, and skipped check.
