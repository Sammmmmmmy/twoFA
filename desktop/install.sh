#!/bin/bash
# 重新编译并安装到「应用程序」
set -euo pipefail
cd "$(dirname "$0")"

./build.sh

TARGET="/Applications/TwoFAWidget.app"
if [ -d "$TARGET" ]; then
    pkill -f "$TARGET/Contents/MacOS/TwoFAWidget" 2>/dev/null || true
    sleep 1
    rm -rf "$TARGET"
fi

ditto "build/TwoFAWidget.app" "$TARGET"
xattr -dr com.apple.quarantine "$TARGET" 2>/dev/null || true

# 注册小组件扩展（先重启 pkd，否则会读到旧缓存）
APPEX="$TARGET/Contents/PlugIns/TwoFAWidgetExtension.appex"
if [ -d "$APPEX" ]; then
    killall pkd 2>/dev/null || true
    sleep 1
    pluginkit -a "$APPEX" 2>/dev/null || true
    pluginkit -e use -i local.twofa.widget.extension 2>/dev/null || true
fi

echo "已安装: $TARGET"
echo "打开: open \"$TARGET\""
