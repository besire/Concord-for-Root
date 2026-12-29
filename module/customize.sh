#!/system/bin/sh
[ "$ARCH" = arm64 ] || abort "需要 arm64 Android"
[ "$API" -ge 24 ] || abort "需要 Android 7.0 或更高版本"
[ -n "$KSU" ] || abort "请通过 KernelSU 管理器安装"
set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in bin/concord bin/ctl service.sh uninstall.sh bridge.sh action.sh; do
  [ -s "$MODPATH/$f" ] || abort "缺少文件 $f"
  set_perm "$MODPATH/$f" 0 0 0755
done
for f in webroot/index.html webroot/ui.css webroot/app.js webroot/manager.js; do
  [ -s "$MODPATH/$f" ] || abort "缺少面板文件 $f"
done
runtime=/data/adb/concord_root/runtime
mkdir -p "$runtime" || abort "无法创建运行目录"
set_perm /data/adb/concord_root 0 0 0700
set_perm "$runtime" 0 0 0700
for f in geoip.metadb GeoSite.dat; do
  mv -f "$MODPATH/$f" "$runtime/$f" || abort "无法安装 $f"
  set_perm "$runtime/$f" 0 0 0600
done
ui_print "首次安装默认关闭。重启后进入模块 WebUI 导入配置。"
ui_print "启动后按保存的范围接管机主应用 IPv4。停止会关闭开机自启。"
ui_print "设置页可调整应用范围、网络、端口和开机恢复。系统解析保持原路径。"
