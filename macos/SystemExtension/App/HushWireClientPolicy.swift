import CryptoKit
import Foundation

enum HushWireConnectionConsent {
  static let defaultsKey = "hushwire.macos.full-tunnel-consent.v1"
  static let approvedFingerprintsKey = "hushwire.macos.full-tunnel-consents.v2"
  static let maximumStoredFingerprints = 32

  static func fingerprint(configuration: Data, policy: HushWireNetworkPolicy) -> String {
    // Only the digest is persisted. Neither TOML nor keys are put in preferences.
    struct Scope: Encodable {
      let revision = "ipv4-full-ipv6-blocked-v1"
      let configurationDigest: Data
      let routePolicy: String
      let dnsServers: [String]
    }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    let scope = Scope(
      configurationDigest: Data(SHA256.hash(data: configuration)),
      routePolicy: policy.routePolicy.rawValue, dnsServers: policy.dnsServers)
    // Scope consists only of infallibly encodable strings/data/arrays.
    let encoded = try! encoder.encode(scope)
    return SHA256.hash(data: encoded).map { String(format: "%02x", $0) }.joined()
  }

  static func isApproved(
    _ fingerprint: String,
    in defaults: UserDefaults = .standard
  ) -> Bool {
    if defaults.string(forKey: defaultsKey) == fingerprint {
      return true
    }
    let stored = defaults.stringArray(forKey: approvedFingerprintsKey) ?? []
    return stored.contains(fingerprint)
  }

  static func recordApproval(
    _ fingerprint: String,
    in defaults: UserDefaults = .standard
  ) {
    var stored = defaults.stringArray(forKey: approvedFingerprintsKey) ?? []
    if let legacy = defaults.string(forKey: defaultsKey), !legacy.isEmpty,
      !stored.contains(legacy)
    {
      stored.append(legacy)
    }
    stored.removeAll { $0 == fingerprint }
    stored.append(fingerprint)
    if stored.count > maximumStoredFingerprints {
      stored.removeFirst(stored.count - maximumStoredFingerprints)
    }
    defaults.set(stored, forKey: approvedFingerprintsKey)
    defaults.set(fingerprint, forKey: defaultsKey)
  }
}

enum HushWireAppLocationPolicy {
  static func isInstalledInApplicationsFolder(bundleURL: URL = Bundle.main.bundleURL) -> Bool {
    let path = bundleURL.standardizedFileURL.resolvingSymlinksInPath().path
    return path.hasPrefix("/Applications/")
  }
}

enum HushWireExtensionUpdatePolicy {
  static func isCurrent(installedBuild: String?, bundledBuild: String?) -> Bool {
    guard let installedBuild, !installedBuild.isEmpty,
      let bundledBuild, !bundledBuild.isEmpty
    else { return false }
    // Never downgrade a newer extension installed by another app copy.
    return installedBuild.compare(bundledBuild, options: .numeric) != .orderedAscending
  }

  static func shouldAutomaticallyUpdate(
    needsUpdate: Bool, vpnStateKnown: Bool, disconnected: Bool,
    busy: Bool, attempted: Bool
  ) -> Bool {
    needsUpdate && vpnStateKnown && disconnected && !busy && !attempted
  }
}
