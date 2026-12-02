#!/bin/bash
# %post: pick up a new or changed unit file
systemctl daemon-reload >/dev/null 2>&1 || true
