#!/usr/bin/env bash
set -e
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ ! -x "$APP_DIR/omnirtsp" ]; then
  echo "Building OmniView RTSP first..."
  (cd "$APP_DIR" && make)
fi

SERVICE_FILE="/etc/systemd/system/omniview-rtsp.service"
sudo tee "$SERVICE_FILE" >/dev/null <<EOF
[Unit]
Description=OmniView RTSP NVR Hub
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$APP_DIR
ExecStart=$APP_DIR/omnirtsp --data-dir $APP_DIR/omniview_data --port 8088 --node
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now omniview-rtsp.service
echo "[OK] Installed & started omniview-rtsp.service! Open http://127.0.0.1:8088"
