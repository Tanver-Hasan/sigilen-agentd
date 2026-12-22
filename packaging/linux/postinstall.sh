#!/bin/sh
# Runs after the files are in place, on install and on upgrade (deb: configure;
# rpm: 1 or 2). It never enables or starts the service: the host has to be
# enrolled first.
set -e

name=sigilen-agentd
state=/var/lib/sigilen-agentd

# deb also calls this to undo a failed removal or upgrade.
case "${1:-}" in
  abort-*) exit 0 ;;
esac

if ! getent group "$name" >/dev/null; then
  groupadd --system "$name"
fi
if ! getent passwd "$name" >/dev/null; then
  nologin=/usr/sbin/nologin
  [ -x "$nologin" ] || nologin=/sbin/nologin
  useradd --system --gid "$name" --home-dir "$state" --no-create-home \
    --shell "$nologin" --comment "Sigilen connector agent" "$name"
fi

# Created here, not shipped in the package, so removing the package never
# touches the credentials in it.
if [ ! -d "$state" ]; then
  install -d -o "$name" -g "$name" -m 0700 "$state"
fi
chown "root:$name" /etc/sigilen-agentd
chmod 0750 /etc/sigilen-agentd

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || :
  # After an upgrade: restarts the service only if it is running.
  systemctl try-restart "$name.service" || :
fi

if [ ! -e "$state/state.json" ]; then
  cat <<EOF
sigilen-agentd is installed but not started. Enroll this host, then start it:
  sudo -u $name sigilen-agentd enroll --code-file - \\
    --control-plane <control plane URL> --state $state/state.json
  sudo systemctl enable --now $name
EOF
fi
