#!/usr/bin/env bash
# Installs pi-sentinel-shipper on a Raspberry Pi (Raspbian 9 Stretch or later).
# Idempotent: safe to run again. It does not start the service.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo ./install.sh"; exit 1; }
cd "$(dirname "$0")"

USER_NAME=sentinel-shipper
ETC=/etc/sentinel-shipper
OPT=/opt/sentinel-shipper
STATE=/var/lib/sentinel-shipper

echo "[1/5] Service user"
id "$USER_NAME" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$STATE" \
    --shell /usr/sbin/nologin --groups adm "$USER_NAME"

echo "[2/5] Folders"
install -d -o root -g root -m 0755 "$OPT"
install -d -o root -g "$USER_NAME" -m 0750 "$ETC"
install -d -o "$USER_NAME" -g "$USER_NAME" -m 0700 "$STATE"

echo "[3/5] Certificate (the private key never leaves this device)"
if [ ! -f "$ETC/key.pem" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 730 \
        -subj "/CN=$(hostname)-sentinel-shipper" \
        -keyout "$ETC/key.pem" -out "$ETC/cert.pem" 2>/dev/null
fi
chown "$USER_NAME:$USER_NAME" "$ETC/key.pem"; chmod 0400 "$ETC/key.pem"
chown "root:$USER_NAME" "$ETC/cert.pem";      chmod 0444 "$ETC/cert.pem"

echo "[4/5] Shipper, configuration and systemd unit"
install -o root -g root -m 0755 pi_sentinel_shipper.py "$OPT/pi_sentinel_shipper.py"
[ -f "$ETC/config.json" ] || install -o root -g "$USER_NAME" -m 0640 config.example.json "$ETC/config.json"
install -o root -g root -m 0644 sentinel-shipper.service /etc/systemd/system/sentinel-shipper.service
systemctl daemon-reload

echo "[5/5] Checks"
sudo -u "$USER_NAME" test -r /var/log/auth.log && echo "  can read auth.log" || echo "  WARNING: cannot read auth.log"
sudo -u "$USER_NAME" test -r /var/log/pihole.log && echo "  can read pihole.log" || echo "  WARNING: cannot read pihole.log"
grep -q "^nameserver 127.0.0.1" /etc/resolv.conf && \
    echo "  note: this Pi resolves through Pi-hole; keep exclude_domains in config.json"

cat <<EOF

Done. Next steps:
  1. Copy $ETC/cert.pem to the machine where you run azure/deploy.sh.
  2. Run azure/deploy.sh and put its output values into $ETC/config.json.
  3. Test:   sudo -u $USER_NAME python3 $OPT/pi_sentinel_shipper.py -c $ETC/config.json --test-token
  4. Start:  sudo systemctl enable --now sentinel-shipper
EOF
