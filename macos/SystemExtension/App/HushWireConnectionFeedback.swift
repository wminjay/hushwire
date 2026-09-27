import Foundation

/// Presentation only. A timeout never stops a shared tunnel or asserts that routes were removed.
struct HushWireConnectionFeedback {
  enum Phase: String {
    case idle, validating, starting, waiting, preparing, authenticating, installing
    case ready, cancelled, failed, unconfirmed

    var title: String {
      switch self {
      case .idle: "未连接"
      case .validating: "正在校验配置与解析服务器"
      case .starting: "正在启动系统扩展"
      case .waiting: "正在传递隧道配置"
      case .preparing: "扩展正在解析配置与服务器地址"
      case .authenticating: "正在与服务器认证握手"
      case .installing: "正在应用路由与 DNS"
      case .ready: "隧道已就绪"
      case .cancelled: "已取消连接"
      case .failed: "连接失败"
      case .unconfirmed: "连接状态未确认"
      }
    }

    var isConnecting: Bool {
      switch self {
      case .validating, .starting, .waiting, .preparing, .authenticating, .installing: true
      default: false
      }
    }
  }

  struct Entry: Identifiable {
    let id = UUID()
    let date: Date
    let source: String
    let message: String
  }

  private(set) var attemptID = UUID()
  private(set) var phase = Phase.idle
  private(set) var failure: String?
  private(set) var entries: [Entry] = []
  private(set) var elapsedSeconds = 0
  private var startedAtUptime: TimeInterval?
  private var providerRunID: String?
  private var providerEvents = Set<String>()

  var isConnecting: Bool { phase.isConnecting }

  mutating func begin(now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
    attemptID = UUID()
    failure = nil
    elapsedSeconds = 0
    startedAtUptime = now
    providerRunID = nil
    providerEvents = []
    record("开始新的连接尝试")
    advance(.validating)
  }

  mutating func advance(_ next: Phase) {
    guard phase != next else { return }
    phase = next
    record(next.title)
  }

  mutating func fail(_ reason: String, replacingGenericFailure: Bool = false) {
    // Preserve the useful first error when teardown delivers a second, generic error.
    guard failure == nil || phase == .unconfirmed || replacingGenericFailure else { return }
    failure = Self.safeText(reason)
    phase = .failed
    record("连接失败：\(reason)")
  }

  mutating func cancel() {
    attemptID = UUID()  // Invalidate validation/error callbacks from the cancelled attempt.
    failure = nil
    advance(.cancelled)
  }

  mutating func ready() {
    guard phase != .failed, phase != .cancelled else { return }
    failure = nil
    advance(.ready)
  }

  mutating func tick(now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
    guard isConnecting, let startedAtUptime else { return }
    elapsedSeconds = max(0, Int(now - startedAtUptime))
    guard elapsedSeconds >= 45 else { return }
    failure = "45 秒内未收到隧道就绪确认。系统会话可能仍在启动；可取消连接后重试，并查看下方日志。"
    advance(.unconfirmed)
    record(failure!)
  }

  mutating func record(_ message: String, source: String = "客户端", at date: Date = Date()) {
    let safe = Self.safeText(message)
    guard entries.last?.message != safe || entries.last?.source != source else { return }
    entries.append(Entry(date: date, source: source, message: safe))
    if entries.count > 150 { entries.removeFirst(entries.count - 150) }
  }

  mutating func mergeProviderEvents(_ diagnostics: [String: Any]) {
    guard let runID = diagnostics["runID"] as? String else { return }
    if runID != providerRunID {
      providerRunID = runID
      providerEvents = []
    }
    for event in diagnostics["events"] as? [[String: Any]] ?? [] {
      guard let message = event["message"] as? String,
        let timestamp = event["date"] as? Double
      else { continue }
      let key = "\(timestamp):\(message)"
      if providerEvents.insert(key).inserted {
        record(message, source: "扩展", at: Date(timeIntervalSinceReferenceDate: timestamp))
      }
    }
    // The provider sends a bounded rolling buffer; retaining only that buffer also bounds dedup state.
    providerEvents = Set(
      (diagnostics["events"] as? [[String: Any]] ?? []).compactMap {
        guard let text = $0["message"] as? String, let date = $0["date"] as? Double else {
          return nil
        }
        return "\(date):\(text)"
      })
  }

  mutating func clearLog() { entries = [] }

  var logText: String {
    let formatter = DateFormatter()
    formatter.dateFormat = "HH:mm:ss.SSS"
    return entries.map { "\(formatter.string(from: $0.date)) [\($0.source)] \($0.message)" }
      .joined(separator: "\n")
  }

  static func safeText(_ text: String) -> String {
    // Parser errors may quote a malformed TOML line without its assignment prefix.
    let redacted = HushWireRedactor.redact(text).replacingOccurrences(
      of: #"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])"#,
      with: "<redacted-key>", options: .regularExpression)
    return String(redacted.prefix(2_000))
  }
}
