#!/system/bin/sh
SKIPUNZIP=0

ui_print "- Installing FlClash Root Edition (Native TUN)"
if [ "$ARCH" != "arm64" ]; then
  abort "! Unsupported architecture: $ARCH (ARM64 required)"
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin/flclash-rootd" 0 0 0755
set_perm "$MODPATH/bin/FlClashCore" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
[ -f "$MODPATH/action.sh" ] && set_perm "$MODPATH/action.sh" 0 0 0755

mkdir -p /data/adb/flclash-root/run /data/adb/flclash-root/runtime /data/adb/flclash-root/logs
chmod 0700 /data/adb/flclash-root /data/adb/flclash-root/run /data/adb/flclash-root/runtime

ui_print "- FlClash Root Edition module installed"
ui_print "- Reboot or run action to start flclash-rootd"
