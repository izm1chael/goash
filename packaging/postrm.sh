#!/bin/sh
# postrm — runs after package removal. Conservative: does not delete config,
# the goash user/group, or any GeoIP data the operator may have provisioned.
set -e

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

cat <<'EOF'
goash removed.

The following are intentionally NOT deleted:
  /etc/goash/       — your configuration
  goash system user/group

To purge everything:
  sudo rm -rf /etc/goash
  sudo userdel goash && sudo groupdel goash
EOF

exit 0
