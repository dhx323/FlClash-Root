#!/system/bin/sh
MODDIR="${0%/*}"
ROOT_DIR="/data/adb/flclash-root"
PID_FILE="$ROOT_DIR/run/daemon.pid"
LOG_FILE="$ROOT_DIR/logs/daemon.log"

while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 2
done

# Ensure /dev/net/tun exists for standalone Mihomo Core.
if [ ! -e /dev/net/tun ] && [ -e /dev/tun ]; then
  mkdir -p /dev/net
  ln -sf /dev/tun /dev/net/tun
fi

mkdir -p "$ROOT_DIR/run" "$ROOT_DIR/runtime" "$ROOT_DIR/logs"
chmod 0700 "$ROOT_DIR" "$ROOT_DIR/run" "$ROOT_DIR/runtime"

if [ -f "$PID_FILE" ]; then
  OLD_PID="$(cat "$PID_FILE" 2>/dev/null)"
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
    exit 0
  fi
fi

export FLCLASH_ROOT_DIR="$ROOT_DIR"
export FLCLASH_CORE_BIN="$MODDIR/bin/FlClashCore"
"$MODDIR/bin/flclash-rootd" >>"$LOG_FILE" 2>&1 &
echo "$!" >"$PID_FILE"
