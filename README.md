# MYSign 时效校验 dylib（expiry.dylib）

iOS 13+ 的 arm64 动态库，由 `Bootstrap.m` 的 `__attribute__((constructor))` 在 App `main()` 之前调用 `mysign_expiry_entry()`，执行：

1. 读取并验签 `Payload/<App>.app/MYSignExpiry.json`（Ed25519，公钥随包下发，不编译进 dylib）；
2. 读取并验签本地缓存 `Library/Application Support/MYSignExpiry/cache.json`（上次服务器返回的 `{payload,sig}` 原文）；
3. 3 秒超时联网 `POST {api_base}/api/v1/expiry/check`，用包内 X25519 私钥 + 响应 ek 做 ECDH、HKDF-SHA256 派生会话密钥、AES-256-GCM 解密、Ed25519 验签并校验 `v/job_id/bundle_id/nonce/kid`；
4. 合法在线响应优先（以服务器 `expired` 判定，并写入缓存）；网络失败/校验失败时回退缓存，否则回退包内 `expires_at`，用本机时间比较；
5. 到期（或包内配置缺失/验签失败）时在主线程弹出 `UIAlertController`，点“确定”后 `exit(0)`。

## 构建（需在 macOS 上完成）

```bash
cd dylib
chmod +x build-ios.sh   # 如首次检出无可执行位
./build-ios.sh
cp expiry_ios_arm64.dylib ../MYSignServer/internal/expirybin/expiry_ios_arm64.dylib
cd ../MYSignServer
go build ./...
```

- 目标：`arm64-apple-ios13.0`，`-emit-library`，`install_name=@executable_path/expiry.dylib`
- 依赖系统框架：Foundation、UIKit、CryptoKit（iOS 13+）
- 仓库里 `internal/expirybin/expiry_ios_arm64.dylib` 目前是**占位文件**：在替换成真正的 Mach-O 产物之前，`expirybin.Extract` 会返回错误，签名任务会直接失败并退款（fail-closed，绝不产出无时效包）。

## 入库与注入

- `internal/expirybin` 通过 `go:embed` 内嵌产物，运行时释放到 `data/expiry-cache/expiry.dylib`；
- worker 在 zsign 之前写 `Payload/<App>.app/MYSignExpiry.json`，再通过 `zsign -l <dylib>` 注入；
- zsign 会把 dylib 复制到 `.app/expiry.dylib` 并添加 `LC_LOAD_DYLIB @executable_path/expiry.dylib`，随后与包内文件一起签名。

## 真机验证清单

- [ ] 正常未到期包：安装启动无感；
- [ ] 时效管理把任务设为过去时间：联网启动 → 弹配置文案 → 点确定退出；
- [ ] 断网启动且包内已到期：同样弹窗退出；断网且包内未到期：正常打开；
- [ ] 在线校验成功后断网：再次启动使用缓存中的服务器到期时间；
- [ ] 时效管理批量 +7 天 / 设时间点：下次联网启动生效；
- [ ] 修改系统/组织弹窗文案：联网启动取新文案，无需重签；离线用包内/缓存旧文案；
- [ ] 篡改响应 ct / 伪造响应 / 重放旧 nonce：解密验签失败，按离线处理；
- [ ] `otool -L Payload/<App>.app/<Binary> | grep expiry.dylib` 确认已注入；
- [ ] 应用删除后：签名任务、短链、已签 IPA 保留，任务与安装页显示快照信息。
