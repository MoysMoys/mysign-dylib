// Package dylib 内嵌 iOS 时效校验 dylib（产物：dylib/expiry_ios_arm64.dylib）。
// go:embed 只能引用当前包目录下的文件，因此内嵌入口放在产物所在目录。
package dylib

import _ "embed"

//go:embed expiry_ios_arm64.dylib
var expiryIOSArm64 []byte

// ExpiryIOSArm64 返回内嵌的 expiry_ios_arm64.dylib 原始字节。
func ExpiryIOSArm64() []byte { return expiryIOSArm64 }
