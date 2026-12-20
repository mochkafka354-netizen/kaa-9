#!/system/bin/sh
SKIPUNZIP=0
ui_print "- Spoofer by Kaa"
ui_print "- Butuh Zygisk Next / Zygisk aktif"
mkdir -p /data/adb/kaaspoof
[ -f /data/adb/kaaspoof/config.txt ] || cp "$MODPATH/config.txt" /data/adb/kaaspoof/config.txt
[ -f /data/adb/kaaspoof/config.txt ] || printf 'global=1\n' > /data/adb/kaaspoof/config.txt
chmod 755 /data/adb/kaaspoof
chmod 644 /data/adb/kaaspoof/config.txt
set_perm_recursive "$MODPATH" 0 0 0755 0644
