import Foundation
import Network

/// Path availability is not proof of Internet access or an authenticated peer.
/// Only interface types are retained; never SSIDs or interface addresses.
struct HushWireNetworkPathSnapshot: Codable, Equatable, Sendable {
  enum Status: String, Codable, Sendable {
    case unknown, available, unavailable, requiresConnection
  }

  var status: Status = .unknown
  var interfaces: [String] = []

  init(status: Status = .unknown, interfaces: [String] = []) {
    self.status = status
    self.interfaces = interfaces
  }

  init(_ path: NWPath) {
    switch path.status {
    case .satisfied: status = .available
    case .unsatisfied: status = .unavailable
    case .requiresConnection: status = .requiresConnection
    @unknown default: status = .unknown
    }
    interfaces = [
      (NWInterface.InterfaceType.wifi, "Wi-Fi"),
      (.cellular, "蜂窝"), (.wiredEthernet, "有线"), (.other, "其他"),
    ].compactMap { path.usesInterfaceType($0.0) ? $0.1 : nil }
  }

  var isUnavailable: Bool { status == .unavailable || status == .requiresConnection }

  var description: String {
    switch status {
    case .unknown: return "尚未获取网络路径"
    case .unavailable: return "无可用网络路径"
    case .requiresConnection: return "网络路径等待建立"
    case .available:
      return "路径可用（\(interfaces.isEmpty ? "未知接口" : interfaces.joined(separator: " / "))）；不代表对端可达"
    }
  }
}

/// All mutations belong to the provider's serial work queue. A new identifier
/// is generated for every accepted startTunnel, even in the same process.
struct HushWireRecoveryDiagnostics: Codable, Equatable, Sendable {
  struct Event: Codable, Equatable, Sendable {
    let date: Date
    let message: String
  }

  let runID: UUID
  let startedAt: Date
  var handshakeCount: UInt64 = 0
  var lastHandshakeAt: Date?
  var udpRebindAttempts: UInt64 = 0
  var udpRebindFailures: UInt64 = 0
  var pathChangeCount: UInt64 = 0
  var networkPath = HushWireNetworkPathSnapshot()
  private(set) var events: [Event] = []

  init() {
    runID = UUID()
    startedAt = Date()
  }

  mutating func record(_ message: String, at date: Date = Date()) {
    events.append(Event(date: date, message: message))
    if events.count > 30 { events.removeFirst(events.count - 30) }
  }

  mutating func recordHandshake(at date: Date = Date()) {
    handshakeCount &+= 1
    lastHandshakeAt = date
    record("认证握手完成，第 \(handshakeCount) 次", at: date)
  }

  mutating func recordRebind(succeeded: Bool, silenceMilliseconds: UInt64) {
    udpRebindAttempts &+= 1
    if !succeeded { udpRebindFailures &+= 1 }
    record(
      "UDP 重绑定第 \(udpRebindAttempts) 次：\(succeeded ? "已提交" : "失败")；认证静默 \(silenceMilliseconds) ms（不代表握手成功）"
    )
  }

  mutating func recordPath(_ path: HushWireNetworkPathSnapshot) -> Bool {
    guard path != networkPath else { return false }
    if networkPath.status != .unknown { pathChangeCount &+= 1 }
    networkPath = path
    record("网络路径：\(path.description)")
    return true
  }
}
