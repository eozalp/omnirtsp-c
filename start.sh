#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

if [ ! -x ./omnirtsp ]; then
  echo "[INFO] Building OmniView RTSP..."
  make
fi

if [ -f omniview.pid ] && kill -0 "$(cat omniview.pid)" 2>/dev/null; then
  echo "[INFO] OmniView is already running (PID $(cat omniview.pid))."
  exit 0
fi

nohup ./omnirtsp --data-dir ./omniview_data --port 8088 --node > omniview.log 2>&1 &
echo $! > omniview.pid
sleep 1
echo "============================================================"
echo " OmniView RTSP is running! (PID $(cat omniview.pid))"
echo " Open in browser: http://127.0.0.1:8088"
echo " Default login  : admin / omniview"
echo " To stop safely : ./stop.sh"
echo "============================================================"
grep "Web UI" omniview.log || true
