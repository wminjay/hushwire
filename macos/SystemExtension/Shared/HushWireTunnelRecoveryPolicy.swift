import Foundation

/// iOS fail-open policy: after the configured liveness timeout, permit a
/// bounded recovery window, then terminate the tunnel (including its DNS).
enum HushWireTunnelRecoveryPolicy {
  static let recoveryWindowMilliseconds: UInt64 = 30_000
  static let retryCooldown: TimeInterval = 30

  enum Decision: Equatable {
    case healthy, recovering, disconnect
  }

  static func evaluate(silenceMilliseconds: UInt64, timeoutMilliseconds: UInt64) -> Decision {
    guard timeoutMilliseconds > 0 else { return .healthy }
    guard silenceMilliseconds >= timeoutMilliseconds else { return .healthy }
    return silenceMilliseconds - timeoutMilliseconds >= recoveryWindowMilliseconds
      ? .disconnect : .recovering
  }
}
