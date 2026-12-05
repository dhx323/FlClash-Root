#!/usr/bin/env bash
set -euo pipefail

MOD_DIR="/data/adb/modules/flclash_root"
ROOT_DIR="/data/adb/flclash-root"
PKG="com.follow.clash"
REMOVE_APK="${1:-}"

ADB_BIN="${ADB_BIN:-$(command -v adb 2>/dev/null || true)}"
if [ -z "$ADB_BIN" ] && [ -x "${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb" ]; then
  ADB_BIN="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
fi

adb_cmd() {
  "$ADB_BIN" "$@"
}

cleanup_cmd="
if [ -x $MOD_DIR/bin/flclash-rootd ]; then
  $MOD_DIR/bin/flclash-rootd --stop || true
  $MOD_DIR/bin/flclash-rootd --cleanup-routes || true
fi
if [ -f $ROOT_DIR/run/daemon.pid ]; then
  kill \$(cat $ROOT_DIR/run/daemon.pid 2>/dev/null) 2>/dev/null || true
fi
for k in /data/adb/ksud /data/adb/ksu/bin/ksud \$(command -v ksud 2>/dev/null); do
  if [ -n \"\$k\" ] && [ -x \"\$k\" ]; then
    \$k module uninstall flclash_root || true
    break
  fi
done
rm -rf $ROOT_DIR $MOD_DIR
rm -f /data/user/0/$PKG/files/.flclash_root_ipc.json /data/user/0/$PKG.dev/files/.flclash_root_ipc.json
"

echo "==> Uninstalling FlClash Root Edition KernelSU module & restoring native network..."
if [ -n "$ADB_BIN" ] && adb_cmd get-state >/dev/null 2>&1; then
  adb_cmd shell "su -c '$cleanup_cmd'"
  echo "==> Verifying ip rule table 2022 / prio 9000..9299 cleanup:"
  adb_cmd shell "su -c 'ip rule show | grep -E \"^(9[0-2][0-9]{2}):\" || echo CLEAN'"
  if [ "$REMOVE_APK" = "--remove-apk" ]; then
    adb_cmd uninstall "$PKG" || true
  fi
else
  su -c "$cleanup_cmd"
  if [ "$REMOVE_APK" = "--remove-apk" ]; then
    pm uninstall "$PKG" || true
  fi
fi

echo "==> Uninstall & route cleanup complete."
