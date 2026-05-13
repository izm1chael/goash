#!/bin/sh
# postinst — runs after apt install / dnf install.
set -e

if ! getent group goash >/dev/null 2>&1; then
    groupadd --system goash
fi
if ! getent passwd goash >/dev/null 2>&1; then
    useradd --system --gid goash --no-create-home \
            --shell /usr/sbin/nologin --comment "goash daemon" goash
fi

# Secure the env file so only goash can read secrets stored there.
if [ -f /etc/goash/goash.env ]; then
    chown root:goash /etc/goash/goash.env
    chmod 0640 /etc/goash/goash.env
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

cat <<'EOF'
goash installed.

Next steps:
  1. Edit /etc/goash/goash.env — set GOASH_BASE_URL to your public URL
  2. Front goash with a TLS-terminating reverse proxy (Caddy, Nginx, Traefik)
  3. Enable and start the daemon:
       sudo systemctl enable --now goash

Docs: https://github.com/izm1chael/goash
EOF

exit 0
