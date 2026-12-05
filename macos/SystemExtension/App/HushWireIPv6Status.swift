import Foundation

/// Only a live provider report may claim IPv6 blocking; the saved policy alone
/// cannot prove the user approved the new extension instead of retaining an old one.
struct HushWireIPv6Status {
  var policy: HushWireIPv6Policy?
  var active = false
  var droppedPackets: UInt64 = 0
  var droppedBytes: UInt64 = 0

  init() {}

  init(providerStatus: [String: Any]) {
    policy = (providerStatus["ipv6Policy"] as? String).flatMap(HushWireIPv6Policy.init(rawValue:))
    active =
      (providerStatus["ipv6PolicyActive"] as? Bool) == true
      && (providerStatus["running"] as? Bool) == true
    droppedPackets = (providerStatus["ipv6DroppedPackets"] as? NSNumber)?.uint64Value ?? 0
    droppedBytes = (providerStatus["ipv6DroppedBytes"] as? NSNumber)?.uint64Value ?? 0
  }

  func needsAttention(tunnelReady: Bool, fullTunnel: Bool) -> Bool {
    tunnelReady && fullTunnel && (!active || (policy != .blocked && policy != .tunneled))
  }

  func description(
    tunnelReady: Bool,
    fullTunnel: Bool,
    expectsTunneledIPv6: Bool = false
  ) -> String {
    guard tunnelReady else {
      if expectsTunneledIPv6 { return "连接后双栈转发（尚未生效）" }
      return fullTunnel ? "连接后阻断（尚未生效）" : "未接管（系统网络）"
    }
    guard active, let policy else { return "未确认 IPv6 状态" }
    switch policy {
    case .blocked: return "已阻断（不转发）"
    case .bypassed: return fullTunnel ? "未阻断：仍可能直连" : "未接管（直连）"
    case .tunneled: return "已加密转发（双栈隧道）"
    }
  }
}
