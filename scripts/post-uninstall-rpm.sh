#!/bin/bash
# %postun: $1 is 0 on erase and 1 or more on upgrade. On upgrade, restart a
# running service so the new binary and unit file take effect.
systemctl daemon-reload >/dev/null 2>&1 || true
if [ "${1:-0}" -ge 1 ]; then
    systemctl try-restart panhandle >/dev/null 2>&1 || true
fi
