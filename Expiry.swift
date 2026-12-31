// MYSign IPA 使用时效校验 dylib（最低 iOS 16，arm64，CryptoKit）
// Bootstrap.m 的 constructor 只挂启动完成通知（不在 main() 之前做网络/UIKit 调用），
// 启动完成后调用 mysign_expiry_entry()（校验在后台队列执行）：
//   1. 读包内 MYSignExpiry.json 并验签（Ed25519）；
//   2. 读本地缓存 Library/Application Support/MYSignExpiry/cache.json 并验签；
//   3. 3 秒超时联网 POST {api_base}/api/v1/expiry/check（X25519 + HKDF-SHA256 + AES-256-GCM）；
//   4. 在线合法响应优先（并写入缓存）；失败回退缓存/包内到期时间；
//   5. 到期（或配置无效）弹 UIAlertController，点确定后 exit(0)。
import Foundation
import UIKit
import CryptoKit
import Darwin

private let hkdfInfoData = Data("mysign-expiry-v1".utf8)
private let aadData = Data("mysign-expiry-v1".utf8)
private let defaultPopupText = "使用期限已到，请联系管理员重新签名"
private let expiryConfigName = "MYSignExpiry"
private let requestTimeout: TimeInterval = 3.0

private struct LocalPayload: Codable {
    let v: Int
    let job_id: Int64
    let org_id: Int64
    let bundle_id: String
    let kid: String
    let token: String
    let x25519_private: String
    let ed25519_public: String
    let expires_at: Int64
    let popup_text: String
    let api_base: String
}

private struct Envelope: Codable {
    let payload: String
    let sig: String
}

private struct CheckPayload: Codable {
    let v: Int
    let job_id: Int64
    let bundle_id: String
    let nonce: String
    let expires_at: Int64
    let server_time: Int64
    let expired: Bool
    let popup_text: String
}

private struct SealedResponse: Codable {
    let kid: String
    let ek: String
    let iv: String
    let ct: String
}

private struct LocalState {
    let payload: LocalPayload
    let publicKey: Curve25519.Signing.PublicKey
}

private struct VerifiedCheck {
    let payload: CheckPayload
    /// 已验签成功的 {payload,sig} 原始 JSON 字节，写入缓存（每次加载重新验签）。
    let envelopeBytes: Data
}

// MARK: - 文件路径

private func configFileURL() -> URL? {
    if let u = Bundle.main.url(forResource: expiryConfigName, withExtension: "json") {
        return u
    }
    let u = Bundle.main.bundleURL.appendingPathComponent(expiryConfigName + ".json")
    return FileManager.default.fileExists(atPath: u.path) ? u : nil
}

private func cacheDirectoryURL() -> URL? {
    guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
        return nil
    }
    return base.appendingPathComponent("MYSignExpiry", isDirectory: true)
}

private func cacheFileURL() -> URL? {
    return cacheDirectoryURL()?.appendingPathComponent("cache.json")
}

// MARK: - 验签

private func openEnvelope(_ data: Data, publicKey: Curve25519.Signing.PublicKey) -> (payloadBytes: Data, payload: CheckPayload)? {
    guard let env = try? JSONDecoder().decode(Envelope.self, from: data),
          let payloadBytes = Data(base64Encoded: env.payload),
          let sig = Data(base64Encoded: env.sig),
          publicKey.isValidSignature(sig, for: payloadBytes),
          let payload = try? JSONDecoder().decode(CheckPayload.self, from: payloadBytes),
          payload.v == 1 else {
        return nil
    }
    return (payloadBytes, payload)
}

private func loadLocalState() -> LocalState? {
    guard let url = configFileURL(), let cfgData = try? Data(contentsOf: url) else {
        return nil
    }
    guard let env = try? JSONDecoder().decode(Envelope.self, from: cfgData),
          let payloadData = Data(base64Encoded: env.payload),
          let sigData = Data(base64Encoded: env.sig),
          let local = try? JSONDecoder().decode(LocalPayload.self, from: payloadData),
          local.v == 1 else {
        return nil
    }
    guard let pubRaw = Data(base64Encoded: local.ed25519_public),
          let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: pubRaw),
          pub.isValidSignature(sigData, for: payloadData) else {
        return nil
    }
    if let bid = Bundle.main.bundleIdentifier, !bid.isEmpty, bid != local.bundle_id {
        return nil
    }
    return LocalState(payload: local, publicKey: pub)
}

private func loadCache(local: LocalState) -> VerifiedCheck? {
    guard let url = cacheFileURL(), let data = try? Data(contentsOf: url),
          let opened = openEnvelope(data, publicKey: local.publicKey) else {
        return nil
    }
    let p = opened.payload
    guard p.job_id == local.payload.job_id, p.bundle_id == local.payload.bundle_id else {
        return nil
    }
    return VerifiedCheck(payload: p, envelopeBytes: data)
}

private func saveCache(envelopeBytes: Data) {
    guard let dir = cacheDirectoryURL(), let file = cacheFileURL() else { return }
    do {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: nil)
        try envelopeBytes.write(to: file, options: .atomic)
    } catch {
        // 缓存写入失败不影响本次启动判定
    }
}

// MARK: - 联网校验

private func randomNonceBase64() -> String {
    var rng = SystemRandomNumberGenerator()
    var bytes = [UInt8](repeating: 0, count: 16)
    for i in 0..<bytes.count {
        bytes[i] = UInt8.random(in: 0...255, using: &rng)
    }
    return Data(bytes).base64EncodedString()
}

private func openSealedResponse(_ resp: SealedResponse, local: LocalState, nonce: String) -> VerifiedCheck? {
    let lp = local.payload
    guard resp.kid == lp.kid else { return nil }
    guard let ekData = Data(base64Encoded: resp.ek), ekData.count == 32,
          let ivData = Data(base64Encoded: resp.iv), ivData.count == 12,
          let ctData = Data(base64Encoded: resp.ct), ctData.count >= 16,
          let privData = Data(base64Encoded: lp.x25519_private), privData.count == 32 else {
        return nil
    }
    do {
        let serverPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ekData)
        let clientPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privData)
        let shared = try clientPriv.sharedSecretFromKeyAgreement(with: serverPub)
        let symKey = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: hkdfInfoData, outputByteCount: 32)
        let nonceObj = try AES.GCM.Nonce(data: ivData)
        let ciphertext = ctData.prefix(ctData.count - 16)
        let tag = ctData.suffix(16)
        let box = try AES.GCM.SealedBox(nonce: nonceObj, ciphertext: Data(ciphertext), tag: Data(tag))
        let plain = try AES.GCM.open(box, using: symKey, authenticating: aadData)
        guard let opened = openEnvelope(plain, publicKey: local.publicKey) else { return nil }
        let p = opened.payload
        guard p.v == 1, p.job_id == lp.job_id, p.bundle_id == lp.bundle_id, p.nonce == nonce else {
            return nil
        }
        return VerifiedCheck(payload: p, envelopeBytes: plain)
    } catch {
        return nil
    }
}

private func onlineCheck(local: LocalState) -> VerifiedCheck? {
    let lp = local.payload
    var base = lp.api_base.trimmingCharacters(in: .whitespacesAndNewlines)
    while base.hasSuffix("/") { base.removeLast() }
    if base.isEmpty { return nil }
    guard let url = URL(string: base + "/api/v1/expiry/check") else { return nil }
    let nonce = randomNonceBase64()
    var body: [String: Any] = [
        "job_id": lp.job_id,
        "token": lp.token,
        "nonce": nonce,
        "bundle_id": lp.bundle_id,
    ]
    guard let bodyData = try? JSONSerialization.data(withJSONObject: body, options: []) else { return nil }

    var req = URLRequest(url: url)
    req.httpMethod = "POST"
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    req.setValue("application/json", forHTTPHeaderField: "Accept")
    req.httpBody = bodyData
    req.timeoutInterval = requestTimeout

    let cfg = URLSessionConfiguration.ephemeral
    cfg.timeoutIntervalForRequest = requestTimeout
    cfg.timeoutIntervalForResource = requestTimeout
    cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
    let session = URLSession(configuration: cfg)
    let sem = DispatchSemaphore(value: 0)
    let lock = NSLock()
    var responseData: Data?
    var ok = false
    let task = session.dataTask(with: req) { data, resp, _ in
        var good = false
        var d: Data?
        if let http = resp as? HTTPURLResponse, http.statusCode == 200, let body = data {
            good = true
            d = body
        }
        lock.lock()
        ok = good
        responseData = d
        lock.unlock()
        sem.signal()
    }
    task.resume()
    _ = sem.wait(timeout: .now() + requestTimeout)
    lock.lock()
    let good = ok
    let data = responseData
    lock.unlock()
    session.invalidateAndCancel()
    guard good, let respData = data else { return nil }
    guard let sealed = try? JSONDecoder().decode(SealedResponse.self, from: respData) else { return nil }
    return openSealedResponse(sealed, local: local, nonce: nonce)
}

// MARK: - 到期拦截

private func appDisplayName() -> String {
    let info = Bundle.main.infoDictionary
    let name = (info?["CFBundleDisplayName"] as? String)
        ?? (info?["CFBundleName"] as? String)
        ?? (info?["CFBundleExecutable"] as? String)
        ?? "提示"
    return name.isEmpty ? "提示" : name
}

private func topViewController() -> UIViewController? {
    var root: UIViewController?
    if #available(iOS 15.0, *) {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let active = scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
        root = active?.windows.first(where: { $0.isKeyWindow })?.rootViewController ?? active?.windows.first?.rootViewController
    }
    if root == nil {
        root = UIApplication.shared.windows.first(where: { $0.isKeyWindow })?.rootViewController
            ?? UIApplication.shared.windows.first?.rootViewController
    }
    var top = root
    while let presented = top?.presentedViewController {
        top = presented
    }
    return top
}

private func presentBlockingAlert(message: String, attempt: Int) {
    DispatchQueue.main.async {
        if let vc = topViewController() {
            let alert = UIAlertController(title: appDisplayName(), message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "确定", style: .default, handler: { _ in
                exit(0)
            }))
            vc.present(alert, animated: true, completion: nil)
            // 用户长时间不点确定也保证进程退出，避免停留在被拦截界面。
            DispatchQueue.main.asyncAfter(deadline: .now() + 120) { exit(0) }
            return
        }
        // 主窗口尚未创建：稍后重试（最多约 10 秒）。
        if attempt < 20 {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                presentBlockingAlert(message: message, attempt: attempt + 1)
            }
        } else {
            exit(0)
        }
    }
}

private func blockApp(message: String) {
    // 构造函数在 main() 之前执行：延迟到主 RunLoop 启动后再弹窗。
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
        presentBlockingAlert(message: message, attempt: 0)
    }
}

private func resolveDisplayText(_ popup: String) -> String {
    let t = popup.trimmingCharacters(in: .whitespacesAndNewlines)
    return t.isEmpty ? defaultPopupText : t
}

// MARK: - 入口（由 Bootstrap.m 的启动完成回调调用）

/// 计算是否到期（可能联网，耗时）：不碰 UIApplication，可在后台线程调用。
private func evaluateExpiry() -> (expired: Bool, message: String) {
    guard let local = loadLocalState() else {
        // 包内配置缺失/验签失败：无法确定本地到期时间，按到期处理。
        return (true, "签名校验失败，请重新安装或联系管理员")
    }
    let cache = loadCache(local: local)

    var effectivePopup = local.payload.popup_text
    var expired: Bool

    if let online = onlineCheck(local: local) {
        // 服务器答复为准（不受本机时钟影响），并无论是否到期都写缓存。
        saveCache(envelopeBytes: online.envelopeBytes)
        effectivePopup = online.payload.popup_text
        expired = online.payload.expired
    } else {
        var effectiveExpiresAt = local.payload.expires_at
        if let c = cache {
            effectiveExpiresAt = c.payload.expires_at
            effectivePopup = c.payload.popup_text
        }
        expired = Date().timeIntervalSince1970 >= Double(effectiveExpiresAt)
    }
    return (expired, resolveDisplayText(effectivePopup))
}

@_cdecl("mysign_expiry_entry")
public func mysign_expiry_entry() {
    // 联网/解密放后台队列（不阻塞主线程）；到期弹窗由 blockApp 切回主线程。
    DispatchQueue.global(qos: .userInitiated).async {
        let result = evaluateExpiry()
        if result.expired {
            blockApp(message: result.message)
        }
    }
}
