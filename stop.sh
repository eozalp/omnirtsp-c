#!/usr/bin/env bash
cd "$(dirname "$0")"
if [ -f omniview.pid ]; then
  PID=$(cat omniview.pid)
  if kill -0 "$PID" 2>/dev/null; then
    echo "Stopping OmniView RTSP (PID $PID) and flushing MP4 files..."
    kill -TERM "$PID"
    sleep 1
  fi
  rm -f omniview.pid
  echo "[OK] OmniView stopped cleanly."
else
  pkill -TERM omnirtsp 2>/dev/null && echo "[OK] OmniView stopped." || echo "[INFO] OmniView was not running."
fi
