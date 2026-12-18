---
description: Review Panhandle changes for correctness, security, regressions, documentation drift, and missing tests
agent: panhandle-reviewer
subagent: true
---

Review $ARGUMENTS when supplied; otherwise review the current uncommitted
changes. Use `panhandle_change_scope` and `panhandle_validation_plan` when
available. Report findings first in severity order with file and line
references, then list residual test gaps. Do not edit files.
