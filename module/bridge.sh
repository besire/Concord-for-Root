#!/system/bin/sh
# Only fixed commands and base64 chunks enter the shell. Never evaluate user data.
set -eu
umask 077
ctl=${0%/*}/bin/ctl
case "$1" in
  status|backup|sample|start|stop|rollback|probe|inspect|wifi-list|wifi-current|apps|groups|connections|restart|reload|flush-dns|pause|resume|restore|history|clear-history|checks|log-tail) exec "$ctl" "$1" ;;
  watch|unwatch)
    case "${2:-}" in ''|*[!0-9a-f]*) exit 2 ;; esac
    [ "${#2}" -eq 32 ] || exit 2
    exec "$ctl" "$1" "$2" ;;
  add|sync|activate|remove|append|fetch|import|access|discard|choose|unfix|mode|delay|group-delay|preferences|restore-settings|edit|rules|override|rule-file|disconnect) ;;
  *) exit 2 ;;
esac
case "${2:-}" in ''|*[!0-9a-f]*) exit 2 ;; esac
dir=/data/adb/concord_root/inbox
mkdir -p "$dir"
part=$dir/$2
case "$1" in
  append)
    case "$3" in *[!A-Za-z0-9+/=]*) exit 2 ;; esac
    for busybox in /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox; do
      [ -x "$busybox" ] && break
    done
    printf '%s' "$3" | "$busybox" base64 -d >> "$part"
    ;;
  discard) rm -f "$part" ;;
  *) trap 'rm -f "$part"' EXIT
     "$ctl" "$1" < "$part" ;;
esac
