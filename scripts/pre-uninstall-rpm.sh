#!/bin/bash
# %preun: $1 is the number of panhandle packages left after this transaction, so
# 0 means erase and 1 or more means upgrade. Only stop and disable on erase; an
# upgrade restarts the service from %postun instead.
service_name="panhandle"
if [ "${1:-0}" -eq 0 ]; then
    if systemctl is-active --quiet "$service_name"; then
        echo "panhandle RPM removal requested, stopping the panhandle service"
        systemctl stop "$service_name"
    fi
    systemctl disable "$service_name" 2>/dev/null || true
fi
