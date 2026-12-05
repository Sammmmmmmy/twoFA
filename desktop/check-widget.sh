#!/bin/bash
# 检查组件的注册与加载状态
echo "=== 1. 签名身份 ==="
security find-identity -p codesigning 2>/dev/null | sed -n '2,4p'
security find-identity -v -p codesigning 2>/dev/null | tail -2
CERT="$(security find-certificate -c "Apple Development" -p 2>/dev/null)"
if [ -n "$CERT" ]; then
    echo "  证书有效期: $(echo "$CERT" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)"
fi

echo
echo "=== 2. 扩展签名 ==="
codesign -dv /Applications/TwoFAWidget.app/Contents/PlugIns/TwoFAWidgetExtension.appex 2>&1 \
  | grep -E "Authority|TeamIdentifier|flags"

echo
echo "=== 3. 扩展注册 ==="
pluginkit -m -p com.apple.widgetkit-extension 2>/dev/null | grep -i twofa || echo "  (未注册)"

echo
echo "=== 4. 最近的签名校验失败 ==="
log show --last 10m 2>/dev/null | grep "TwoFAWidgetExtension not valid" | tail -1 || echo "  (无，说明签名已通过)"
