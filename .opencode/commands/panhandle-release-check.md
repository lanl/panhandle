---
description: Check Panhandle release readiness without creating tags or publishing
agent: panhandle-maintainer
---

Load `panhandle-release-verification`, `panhandle-build-test`, and
`panhandle-dependency-maintenance`. Assess release readiness for $ARGUMENTS
when a version or release range is supplied; otherwise assess the current
working tree without inventing a version.

Check version and changelog consistency, man-page metadata, SBOM freshness,
build and test results, audits, and the complete diff. Do not create commits,
tags, releases, or pushes. Report the exact remaining release actions and any
checks that still require a suitable live eBPF host.
