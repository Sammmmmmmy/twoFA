#!/bin/bash
# 编译应用 + 小组件扩展，并打包成 macOS .app
set -euo pipefail
cd "$(dirname "$0")"

# 密钥文件不入库；首次构建时从模板生成
if [ ! -f Sources/Secrets.swift ]; then
    cp Sources/Secrets.example.swift Sources/Secrets.swift
    echo "==> 已从模板创建 Sources/Secrets.swift，请填入自己的密钥后重新构建"
    exit 1
fi

APP_NAME="TwoFAWidget"
EXT_NAME="TwoFAWidgetExtension"
BUILD="build"
SDK="$(xcrun --show-sdk-path --sdk macosx)"
COMMON=(-O -swift-version 5 -sdk "$SDK")
APP_TARGET="arm64-apple-macos13.0"
EXT_TARGET="arm64-apple-macos14.0"

rm -rf "$BUILD"
mkdir -p "$BUILD"

echo "==> 编译应用"
swiftc "${COMMON[@]}" -target "$APP_TARGET" \
    Sources/TOTP.swift Sources/Account.swift Sources/SharedStorage.swift Sources/AccountStore.swift Sources/Secrets.swift \
    Sources/WidgetView.swift Sources/main.swift \
    -o "$BUILD/$APP_NAME" \
    -framework Cocoa -framework SwiftUI -framework CryptoKit -framework WidgetKit

echo "==> 编译校验工具"
swiftc "${COMMON[@]}" -target "$APP_TARGET" \
    Sources/TOTP.swift Sources/Account.swift Sources/SharedStorage.swift Sources/AccountStore.swift Sources/Secrets.swift \
    Tools/main.swift \
    -o "$BUILD/totp-check" \
    -framework Foundation -framework CryptoKit

echo "==> 编译小组件扩展"
swiftc -parse-as-library "${COMMON[@]}" -target "$EXT_TARGET" \
    Sources/TOTP.swift Sources/Account.swift Sources/SharedStorage.swift WidgetExt/TwoFAWidgetExtension.swift \
    -o "$BUILD/$EXT_NAME" \
    -Xlinker -e -Xlinker _NSExtensionMain \
    -framework WidgetKit -framework SwiftUI -framework CryptoKit

echo "==> 打包 .app"
APP="$BUILD/$APP_NAME.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BUILD/$APP_NAME" "$APP/Contents/MacOS/$APP_NAME"
cp Resources/Info.plist "$APP/Contents/Info.plist"
cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"

echo "==> 嵌入小组件扩展"
APPEX="$APP/Contents/PlugIns/$EXT_NAME.appex"
mkdir -p "$APPEX/Contents/MacOS" "$APPEX/Contents/Resources"
cp "$BUILD/$EXT_NAME" "$APPEX/Contents/MacOS/$EXT_NAME"
cp WidgetExt/Info.plist "$APPEX/Contents/Info.plist"

echo "==> 签名"
./script/sign.sh "$APP"

echo "==> 完成: $(pwd)/$APP"
