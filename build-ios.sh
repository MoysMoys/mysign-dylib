#!/usr/bin/env bash
# 在 macOS（Xcode + iOS SDK）上构建 MYSign 时效校验 dylib。
# 产物：expiry_ios_arm64.dylib（arm64-apple-ios13.0，install_name=@executable_path/expiry.dylib）
# 最低支持 iOS 13（CryptoKit 的最低系统版本；iOS 13 及以上设备均可加载）；minos 不是 13.0 会被 expirybin 拒绝注入。
set -euo pipefail

cd "$(dirname "$0")"

if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
  echo "未找到 iOS SDK，请在安装了 Xcode 的 macOS 上执行。" >&2
  exit 1
fi

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
TARGET="arm64-apple-ios13.0"
OUT="expiry_ios_arm64.dylib"

mkdir -p build
xcrun --sdk iphoneos clang -target "$TARGET" -isysroot "$SDK" -fobjc-arc -c Bootstrap.m -o build/Bootstrap.o
xcrun --sdk iphoneos swiftc \
  -target "$TARGET" \
  -sdk "$SDK" \
  -emit-library \
  -module-name MYSignExpiry \
  -Xlinker -install_name -Xlinker "@executable_path/expiry.dylib" \
  -Xlinker -dead_strip \
  Expiry.swift build/Bootstrap.o \
  -o "$OUT"

echo "构建完成: $(pwd)/$OUT"
echo "下一步: 进入 ../MYSignServer 重新编译 mysign（go build ./...）；产物已在本目录，由 go:embed 直接内嵌，无需复制"
