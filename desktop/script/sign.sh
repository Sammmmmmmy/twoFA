#!/bin/bash
# 为 App 和小组件扩展签名：有证书用证书，没有就退回 ad-hoc
set -euo pipefail
cd "$(dirname "$0")/.."

APP="$1"
IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null \
  | grep -E '"(Apple Development|Developer ID Application|Mac Developer)' \
  | head -1 | sed -E 's/^[^"]*"([^"]+)".*/\1/' || true)"

APPEX="$APP/Contents/PlugIns/TwoFAWidgetExtension.appex"

if [ -n "$IDENTITY" ]; then
    echo "   用证书签名: $IDENTITY"
    codesign --force --sign "$IDENTITY" --timestamp=none \
        --entitlements WidgetExt/TwoFAWidgetExtension.entitlements "$APPEX"
    codesign --force --sign "$IDENTITY" --timestamp=none "$APP"
    echo "   小组件应可被系统加载"
else
    echo "   未找到签名证书，使用 ad-hoc（小组件将无法加载）"
    codesign --force --sign - --timestamp=none \
        --entitlements WidgetExt/TwoFAWidgetExtension.entitlements "$APPEX" >/dev/null 2>&1 || true
    codesign --force --sign - "$APP" >/dev/null 2>&1 || true
fi
