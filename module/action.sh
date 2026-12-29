#!/system/bin/sh
ctl=$(dirname "$0")/bin/ctl
status=$("$ctl" status) || { echo "读取服务状态失败"; exit 1; }
case "$status" in
  *'"running":true'*) cmd=stop; label=停止 ;;
  *) cmd=start; label=启动 ;;
esac
if "$ctl" "$cmd" >/dev/null; then
  echo "服务已$label"
else
  echo "服务${label}失败"
  exit 1
fi
