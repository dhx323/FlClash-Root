#!/system/bin/sh
MODDIR="${0%/*}"
ROOT_DIR="/data/adb/flclash-root"
PID_FILE="$ROOT_DIR/run/daemon.pid"

if [ -f "$PID_FILE" ]; then
  PID="$(cat "$PID_FILE" 2>/dev/null)"
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    echo "flclash-rootd is running (PID $PID)"
    "$MODDIR/bin/flclash-rootd" --status 2>/dev/null || true
    exit 0
  fi
fi

echo "Starting flclash-rootd..."
sh "$MODDIR/service.sh"
sleep 1
"$MODDIR/bin/flclash-rootd" --status 2>/dev/null || echo "Started; inspect $ROOT_DIR/logs/daemon.log"
