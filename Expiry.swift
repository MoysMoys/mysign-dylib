// MYSign IPA 使用时效校验 dylib（iOS 13+，arm64，CryptoKit）
// 启动完成后调用 mysign_expiry_entry()，在后台队列中运行，之后每 15 分钟检测一次：
//   1. 能连接服务器时：POST {api_base}/api/v1/expiry/check 取最新到期时间/宽限配置并写入本地缓存；
//   2. 不能连接时：使用本地缓存（若有），否则使用包内 MYSignExpiry.json；
//   3. 时间线全部以“到期时间”为锚点：
//        T < 到期时间                → 不提示；
//        到期时间 <= T < 宽限期结束  → 提示“还有 n 天宽限期”，每 30 分钟重复一次；
//        宽限期结束 <= T < +30 分钟  → 提示“程序将于 30 分钟后关闭”；
//        T >= 宽限期结束 + 30 分钟   → 提示“程序即将关闭”并退出。
import Foundation
import UIKit
import CryptoKit
import Darwin

private let hkdfInfoData = Data("mysign-expiry-v1".utf8)
private let aadData = Data("mysign-expiry-v1".utf8)
private let expiryConfigName = "MYSignExpiry"
private let requestTimeout: TimeInterval = 3.0
private let checkInterval: TimeInterval = 15 * 60
private let graceRepeatInterval: TimeInterval = 30 * 60
private let closeDelay: TimeInterval = 30 * 60
private let defaultGraceDays = 7
private let defaultGraceText = "应用已到期，请及时续费，目前还有{n}天的宽限期。"
private let defaultClosingText = "应用已到期，请及时续费，程序将于30分钟后关闭。"
private let defaultClosedText = "应用已到期，程序即将关闭。"
private let defaultPopupText = "使用期限已到，请联系管理员重新签名"
private let invalidConfigText = "签名校验失败，请重新安装或联系管理员"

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
    let popup_text: String?
    let api_base: String
    let grace_days: Int?
    let grace_text: String?
    let closing_text: String?
    let closed_text: String?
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
    let popup_text: String?
    let grace_days: Int?
    let grace_text: String?
    let closing_text: String?
    let closed_text: String?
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

/// 检测时用到的统一到期配置（来自在线响应、缓存或包内配置）。
private struct ExpiryRules {
    let expiresAt: Int64
    let graceDays: Int
    let graceText: String
    let closingText: String
    let closedText: String
    let legacyPopupText: String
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

private func offsetFileURL() -> URL? {
    return cacheDirectoryURL()?.appendingPathComponent("offset.txt")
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
        // 缓存写入失败不影响本次判定
    }
}

private func saveOffset(_ offset: TimeInterval) {
    guard let dir = cacheDirectoryURL(), let file = offsetFileURL() else { return }
    do {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: nil)
        try String(format: "%.0f", offset).write(to: file, atomically: true, encoding: .utf8)
    } catch {
        // 忽略
    }
}

private func loadOffset() -> TimeInterval? {
    guard let file = offsetFileURL(), let txt = try? String(contentsOf: file, encoding: .utf8) else {
        return nil
    }
    return TimeInterval(txt.trimmingCharacters(in: .whitespacesAndNewlines))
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

// MARK: - 弹窗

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

/// 展示提示弹窗。finalClose = true 时点击“确定”退出，并在 15 秒后强制退出。
private func presentAlert(message: String, finalClose: Bool, attempt: Int) {
    DispatchQueue.main.async {
        guard let vc = topViewController() else {
            if attempt < 40 {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    presentAlert(message: message, finalClose: finalClose, attempt: attempt + 1)
                }
            } else if finalClose {
                exit(0)
            }
            return
        }
        let show = {
            let alert = UIAlertController(title: appDisplayName(), message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "确定", style: .default, handler: { _ in
                if finalClose { exit(0) }
            }))
            vc.present(alert, animated: true, completion: nil)
        }
        // 关闭当前已存在的提示，避免同一次检测叠加多个弹窗。
        if let presented = vc.presentedViewController as? UIAlertController {
            presented.dismiss(animated: false, completion: show)
        } else {
            show()
        }
        if finalClose {
            // 用户长时间不点确定也保证进程退出。
            DispatchQueue.main.asyncAfter(deadline: .now() + 15) { exit(0) }
        }
    }
}

// MARK: - 检测状态

private let expiryQueue = DispatchQueue(label: "com.mysign.expiry.check", qos: .utility)
private var expiryTimer: DispatchSourceTimer?
private var timerStarted = false
private var serverOffset: TimeInterval?
private var lastStage: String = "before"
private var lastGraceAlertAt: TimeInterval?
private var closingShown = false
private var finalShown = false
private var invalidReported = false

private func resolveRules(expiresAt: Int64, graceDays: Int?, graceText: String?, closingText: String?, closedText: String?, legacyPopup: String?) -> ExpiryRules {
    func clean(_ s: String?) -> String {
        return (s ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }
    let gd: Int
    if let d = graceDays, d >= 0, d <= 365 {
        gd = d
    } else {
        gd = defaultGraceDays
    }
    var closed = clean(closedText)
    if closed.isEmpty { closed = defaultClosedText }
    var legacy = clean(legacyPopup)
    if legacy.isEmpty { legacy = defaultPopupText }
    return ExpiryRules(
        expiresAt: expiresAt,
        graceDays: gd,
        graceText: clean(graceText).isEmpty ? defaultGraceText : clean(graceText),
        closingText: clean(closingText).isEmpty ? defaultClosingText : clean(closingText),
        closedText: closed,
        legacyPopupText: legacy
    )
}

private func evaluateRules(_ rules: ExpiryRules, now: TimeInterval) {
    let expiresAt = TimeInterval(rules.expiresAt)
    let graceEnd = expiresAt + TimeInterval(rules.graceDays) * 86400
    let closeAt = graceEnd + closeDelay

    if now < expiresAt {
        if lastStage != "before" {
            lastStage = "before"
            lastGraceAlertAt = nil
            closingShown = false
            finalShown = false
        }
        return
    }
    if now < graceEnd {
        if lastStage != "grace" {
            lastStage = "grace"
            lastGraceAlertAt = nil
            closingShown = false
            finalShown = false
        }
        let remainingDays = max(1, Int(ceil((graceEnd - now) / 86400)))
        let msg = rules.graceText.replacingOccurrences(of: "{n}", with: String(remainingDays))
        if let last = lastGraceAlertAt {
            if now - last < graceRepeatInterval { return }
        }
        lastGraceAlertAt = now
        presentAlert(message: msg, finalClose: false, attempt: 0)
        return
    }
    if now < closeAt {
        if lastStage != "closing" {
            lastStage = "closing"
            closingShown = false
            finalShown = false
        }
        if !closingShown {
            closingShown = true
            presentAlert(message: rules.closingText, finalClose: false, attempt: 0)
        }
        return
    }
    // 宽限期结束 + 30 分钟：最终提示并关闭。
    if !finalShown {
        finalShown = true
        lastStage = "closed"
        presentAlert(message: rules.closedText, finalClose: true, attempt: 0)
    } else {
        // 已进入最终关闭阶段但仍未退出（例如弹窗时 App 进入后台）：尽快退出。
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { exit(0) }
    }
}

private func runCheck() {
    guard let local = loadLocalState() else {
        if !invalidReported {
            invalidReported = true
            presentAlert(message: invalidConfigText, finalClose: true, attempt: 0)
        }
        return
    }
    let lp = local.payload
    let localNow = Date().timeIntervalSince1970

    if let online = onlineCheck(local: local) {
        saveCache(envelopeBytes: online.envelopeBytes)
        let p = online.payload
        let off = TimeInterval(p.server_time) - Date().timeIntervalSince1970
        serverOffset = off
        saveOffset(off)
        let rules = resolveRules(expiresAt: p.expires_at, graceDays: p.grace_days, graceText: p.grace_text,
                                 closingText: p.closing_text, closedText: p.closed_text, legacyPopup: p.popup_text)
        evaluateRules(rules, now: TimeInterval(p.server_time))
        return
    }

    if let cached = loadCache(local: local) {
        let p = cached.payload
        let off: TimeInterval
        if let so = serverOffset {
            off = so
        } else if let persisted = loadOffset() {
            off = persisted
            serverOffset = persisted
        } else if let file = cacheFileURL(), let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
                  let modified = attrs[.modificationDate] as? Date {
            // 首次启动无法联网：用缓存文件的写入时刻近似上次服务器对时时刻。
            off = TimeInterval(p.server_time) - modified.timeIntervalSince1970
        } else {
            off = 0
        }
        let rules = resolveRules(expiresAt: p.expires_at, graceDays: p.grace_days, graceText: p.grace_text,
                                 closingText: p.closing_text, closedText: p.closed_text, legacyPopup: p.popup_text)
        evaluateRules(rules, now: localNow + off)
        return
    }

    // 既无网络也无缓存：使用包内配置的到期时间与宽限配置。
    let rules = resolveRules(expiresAt: lp.expires_at, graceDays: lp.grace_days, graceText: lp.grace_text,
                             closingText: lp.closing_text, closedText: lp.closed_text, legacyPopup: lp.popup_text)
    evaluateRules(rules, now: localNow)
}

// MARK: - 入口（由 Bootstrap.m 的启动完成回调调用）

@_cdecl("mysign_expiry_entry")
public func mysign_expiry_entry() {
    expiryQueue.async {
        if !timerStarted {
            timerStarted = true
            let timer = DispatchSource.makeTimerSource(queue: expiryQueue)
            timer.schedule(deadline: .now() + checkInterval, repeating: checkInterval, leeway: .seconds(5))
            timer.setEventHandler {
                runCheck()
            }
            timer.resume()
            expiryTimer = timer
        }
        runCheck()
    }
}
