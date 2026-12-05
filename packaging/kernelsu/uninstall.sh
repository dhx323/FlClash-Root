#!/system/bin/sh
MODDIR="${0%/*}"
ROOT_DIR="/data/adb/flclash-root"

if [ -x "$MODDIR/bin/flclash-rootd" ]; then
  "$MODDIR/bin/flclash-rootd" --stop >/dev/null 2>&1 || true
  "$MODDIR/bin/flclash-rootd" --cleanup-routes >/dev/null 2>&1 || true
fi

if [ -f "$ROOT_DIR/run/daemon.pid" ]; then
  PID="$(cat "$ROOT_DIR/run/daemon.pid" 2>/dev/null)"
  [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
fi

rm -rf "$ROOT_DIR"
rm -f /data/user/0/com.follow.clash/files/.flclash_root_ipc.json
rm -f /data/user/0/com.follow.clash.dev/files/.flclash_root_ipc.json
