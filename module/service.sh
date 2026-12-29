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
# Wait outside ctl so a stop can revoke the boot intent between attempts.
for delay in 0 1 3 10; do
  [ "$delay" = 0 ] || sleep "$delay"
  disabled && exit 0
  "$MODDIR/bin/ctl" boot >/dev/null && exit 0
  [ -f /data/adb/concord_root/enabled ] || exit 1
done
exit 1
