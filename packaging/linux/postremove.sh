#!/bin/sh
# Removing the package keeps the state folder (the connector's credentials
# and keys) and the account. Only "apt purge" deletes the state and
# /etc/sigilen-agentd; rpm has no purge (see the README's Uninstall section).
set -e

if [ "${1:-}" = purge ]; then
  rm -rf /var/lib/sigilen-agentd /etc/sigilen-agentd
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || :
fi
