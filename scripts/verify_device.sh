#!/usr/bin/env bash
set -euo pipefail

PKG="com.follow.clash"
MOD_DIR="/data/adb/modules/flclash_root"
ROOT_DIR="/data/adb/flclash-root"

ADB_BIN="${ADB_BIN:-$(command -v adb 2>/dev/null || true)}"
if [ -z "$ADB_BIN" ] && [ -x "${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb" ]; then
  ADB_BIN="${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb"
fi

adb_cmd() {
  "$ADB_BIN" "$@"
}

if [ -z "$ADB_BIN" ] || ! adb_cmd get-state >/dev/null 2>&1; then
  echo "SKIPPED: No ADB device connected."
  exit 2
fi

echo "==> Device Info:"
adb_cmd shell getprop ro.product.device
adb_cmd shell getprop ro.build.version.release
adb_cmd shell getprop ro.product.cpu.abi

echo "==> 1. Checking flclash-rootd & FlClashCore processes:"
adb_cmd shell "su -c 'ps -A | grep -E \"flclash-rootd|FlClashCore\"'"

echo "==> 2. Checking authenticated IPC status:"
META_JSON="$(adb_cmd shell "su -c 'cat $ROOT_DIR/run/ipc_meta.json'" | tr -d '\r')"
TOKEN="$(printf '%s' "$META_JSON" | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")"
adb_cmd shell "su -c 'curl -s -H \"X-FlClash-Token: $TOKEN\" http://127.0.0.1:47891/status'"
echo

echo "==> 3. Verifying unauthorized call is rejected:"
UNAUTH_CODE="$(adb_cmd shell "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:47891/status" | tr -d '\r')"
echo "Unauthorized HTTP status: $UNAUTH_CODE"

echo "==> 4. Verifying Native TUN interface & Netlink policy rules (9000..9299):"
adb_cmd shell "su -c 'ip link show flclash0 && ip rule show | grep -E \"^9[0-2][0-9]{2}:\" && ip route show table 2022'"

echo "==> 5. Verifying zero Android VpnService active:"
adb_cmd shell "dumpsys connectivity | grep -i vpn" || true
