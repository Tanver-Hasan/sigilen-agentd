#!/bin/sh
# Stops the service before a removal, not before an upgrade (deb: remove or
# upgrade; rpm: 0 or 1 packages left).
set -e

case "${1:-}" in
  remove | 0)
    if [ -d /run/systemd/system ]; then
      systemctl disable --now sigilen-agentd.service || :
    fi
    ;;
esac
