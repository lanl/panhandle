---
description: Review or update Panhandle dependencies, security checks, and the SPDX SBOM
agent: panhandle-maintainer
---

Load `panhandle-dependency-maintenance` and `panhandle-build-test`. Handle this
request: $ARGUMENTS

If no specific update was requested, inspect the current dependency state and
report available updates and audit findings without changing files. For an
approved update, keep changes compatible and scoped, run locked validation and
security checks, regenerate `panhandle-sbom.spdx` after the final Cargo change,
and review the full diff. Do not use forced npm audit fixes or perform major
upgrades without approval.
