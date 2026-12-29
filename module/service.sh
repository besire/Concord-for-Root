#!/system/bin/sh
MODDIR=${0%/*}
disabled() {
  [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]
}
disabled && exit 0
# A saved app scope requires Android's package service. KernelSU late_start
# may run well before it is available. Do not delay a disabled installation.
if [ -x /system/bin/getprop ] && [ -f /data/adb/concord_root/enabled ]; then
  left=120
  while [ "$left" -gt 0 ] && [ "$(/system/bin/getprop sys.boot_completed)" != 1 ]; do
    disabled && exit 0
    [ -f /data/adb/concord_root/enabled ] || break
    sleep 1
    left=$((left - 1))
  done
fi
disabled || "$MODDIR/bin/ctl" boot >/dev/null
