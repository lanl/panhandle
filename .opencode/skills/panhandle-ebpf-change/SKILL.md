---
name: Panhandle eBPF Change
description: Safely modify and review Panhandle Aya eBPF programs, shared ABI types, loaders, maps, and kernel compatibility assumptions
---

# Panhandle eBPF Change

Use this skill for changes under `panhandle/panhandle-ebpf/`, `panhandle-common`
ABI types, eBPF loaders, BTF offset handling, or monitor code that consumes eBPF
events.

## Inspect first

1. Read the relevant eBPF source, userspace consumer, and loader.
2. Check `panhandle/README.md` for the current kernel and BTF requirements.
3. Search for every use of changed map names, event fields, constants, and
   shared struct layouts before changing them.
4. Identify whether the change affects tracepoints, kprobes, uprobes, LSM
   blocking, cgroups, sockets, or network-bound classification.

Keep userspace and eBPF struct layouts explicitly synchronized. Avoid implicit
padding assumptions, unchecked integer narrowing, and pointer arithmetic that
the verifier cannot prove safe.

## Implementation rules

- Preserve Aya 0.16 and the existing `no_std` eBPF style.
- Keep map capacities and event sizes bounded and intentional.
- Check helper return values and handle missing map entries.
- Avoid unbounded loops, stack growth, and reads beyond verified packet or
  context bounds.
- Treat kernel-version and `CONFIG_DEBUG_INFO_BTF` requirements as part of the
  public behavior, not an implementation detail.
- Add or update userspace tests for parsing, offsets, classification, and
  feature-gating logic whenever practical.
- Do not use `unsafe` without a specific justification and a focused test.

## Validate

Load `panhandle-build-test` and run both stable workspace Clippy and:

```bash
cargo +nightly clippy --locked -p panhandle-ebpf --target bpfel-unknown-none -Z build-std=core --release -- -D warnings
```

Run the workspace tests and release build as well. When loader, attach, or
kernel-visible behavior changes, identify the relevant portion of
`scripts/verify-functionality`, but do not execute the privileged suite without
explicit approval.

If CLI flags, config fields, output, or kernel requirements change, load
`panhandle-docs-maintenance` and update the README files, config examples, and
man page together.
