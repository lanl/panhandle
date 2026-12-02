#!/bin/bash
# %pre: the unit's LogsDirectory= creates /var/log/panhandle at start; creating it
# here too keeps logrotate and admins happy before the first start.
mkdir -p /var/log/panhandle
chmod 0700 /var/log/panhandle
