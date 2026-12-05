#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APK_PATH="${1:-$SCRIPT_DIR/FlClash-Root-Android-arm64.apk}"
MODULE_ZIP="${2:-$SCRIPT_DIR/FlClash-Root-KernelSU.zip}"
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

echo "==> FlClash Root Edition Installer"
if [ ! -f "$APK_PATH" ]; then
  echo "ERROR: APK not found at $APK_PATH" >&2
  exit 1
fi
if [ ! -f "$MODULE_ZIP" ]; then
  echo "ERROR: KernelSU module ZIP not found at $MODULE_ZIP" >&2
  exit 1
fi

if [ -n "$ADB_BIN" ] && adb_cmd get-state >/dev/null 2>&1; then
  echo "==> Detected ADB device: $(adb_cmd get-serialno)"
  ABI="$(adb_cmd shell getprop ro.product.cpu.abi | tr -d '\r')"
  if [ "$ABI" != "arm64-v8a" ]; then
    echo "ERROR: Device ABI is $ABI, expected arm64-v8a" >&2
    exit 1
  fi
  echo "==> Installing APK ($APK_PATH)..."
  adb_cmd install -r -d "$APK_PATH"
  echo "==> Pushing KernelSU module..."
  adb_cmd push "$MODULE_ZIP" /data/local/tmp/FlClash-Root-KernelSU.zip >/dev/null
  KSUD_BIN="$(adb_cmd shell "su -c 'for p in /data/adb/ksud /data/adb/ksu/bin/ksud \$(command -v ksud 2>/dev/null); do [ -x \"\$p\" ] && echo \"\$p\" && break; done'" | tr -d '\r')"
  if [ -n "$KSUD_BIN" ]; then
    echo "==> Flashing module via $KSUD_BIN..."
    adb_cmd shell "su -c '$KSUD_BIN module install /data/local/tmp/FlClash-Root-KernelSU.zip'"
  fi
  echo "==> Stopping existing flclash-rootd if running..."
  adb_cmd shell "su -c '$MOD_DIR/bin/flclash-rootd --stop >/dev/null 2>&1 || true; pkill -x flclash-rootd >/dev/null 2>&1 || true; sleep 1'"
  echo "==> Staging live module runtime at $MOD_DIR..."
  adb_cmd shell "su -c 'mkdir -p $MOD_DIR && unzip -o /data/local/tmp/FlClash-Root-KernelSU.zip -d $MOD_DIR >/dev/null && chmod 0755 $MOD_DIR/bin/flclash-rootd $MOD_DIR/bin/FlClashCore $MOD_DIR/service.sh $MOD_DIR/uninstall.sh $MOD_DIR/action.sh && rm -f /data/local/tmp/FlClash-Root-KernelSU.zip'"
  echo "==> Starting flclash-rootd..."
  adb_cmd shell "su -c 'sh $MOD_DIR/service.sh'"
  sleep 2
  adb_cmd shell "su -c 'cat $ROOT_DIR/run/ipc_meta.json'" || true
else
  echo "==> Running locally on device"
  pm install -r -d "$APK_PATH"
  KSUD_BIN=""
  for p in /data/adb/ksud /data/adb/ksu/bin/ksud "$(command -v ksud 2>/dev/null || true)"; do
    if [ -n "$p" ] && [ -x "$p" ]; then
      KSUD_BIN="$p"
      break
    fi
  done
  if [ -n "$KSUD_BIN" ]; then
    "$KSUD_BIN" module install "$MODULE_ZIP"
  fi
  if [ -x "$MOD_DIR/bin/flclash-rootd" ]; then
    "$MOD_DIR/bin/flclash-rootd" --stop >/dev/null 2>&1 || true
    pkill -x flclash-rootd >/dev/null 2>&1 || true
    sleep 1
  fi
  mkdir -p "$MOD_DIR"
  unzip -o "$MODULE_ZIP" -d "$MOD_DIR" >/dev/null
  chmod 0755 "$MOD_DIR/bin/flclash-rootd" "$MOD_DIR/bin/FlClashCore" "$MOD_DIR/service.sh" "$MOD_DIR/uninstall.sh" "$MOD_DIR/action.sh"
  sh "$MOD_DIR/service.sh"
fi

echo "==> Done! Launch FlClash Root Edition ($PKG) and enable proxy."
