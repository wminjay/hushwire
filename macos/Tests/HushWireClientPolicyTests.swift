import Foundation
import XCTest

final class HushWireClientPolicyTests: XCTestCase {
  func testSameConfigurationAndPolicyKeepConsent() throws {
    let policy = try HushWireNetworkPolicy(routePolicy: .fullTunnel, dnsServers: ["1.1.1.1"])
    let first = HushWireConnectionConsent.fingerprint(
      configuration: Data("profile-a".utf8), policy: policy)
    XCTAssertEqual(
      first,
      HushWireConnectionConsent.fingerprint(configuration: Data("profile-a".utf8), policy: policy))
    XCTAssertEqual(first.count, 64)
    XCTAssertFalse(first.contains("profile-a"))
  }

  func testConfigurationRouteOrDNSChangesInvalidateConsent() throws {
    let configuration = Data("profile-a".utf8)
    let full = try HushWireNetworkPolicy(routePolicy: .fullTunnel, dnsServers: ["1.1.1.1"])
    let approved = HushWireConnectionConsent.fingerprint(configuration: configuration, policy: full)
    XCTAssertNotEqual(
      approved,
      HushWireConnectionConsent.fingerprint(configuration: Data("profile-b".utf8), policy: full))
    for policy in [
      try HushWireNetworkPolicy(routePolicy: .fullTunnel, dnsServers: ["8.8.8.8"]),
      try HushWireNetworkPolicy(routePolicy: .fullTunnel, dnsServers: []),
      try HushWireNetworkPolicy(routePolicy: .splitRoutes, dnsServers: ["1.1.1.1"]),
    ] {
      XCTAssertNotEqual(
        approved,
        HushWireConnectionConsent.fingerprint(configuration: configuration, policy: policy))
    }
  }

  func testConsentPersistsOnlyDigest() throws {
    let suite = "hushwire.test.consent.\(UUID().uuidString)"
    let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let digest = HushWireConnectionConsent.fingerprint(
      configuration: Data("secret-profile".utf8),
      policy: try HushWireNetworkPolicy(routePolicy: .fullTunnel, dnsServers: []))
    defaults.set(digest, forKey: HushWireConnectionConsent.defaultsKey)
    XCTAssertEqual(
      UserDefaults(suiteName: suite)?.string(forKey: HushWireConnectionConsent.defaultsKey), digest)
    XCTAssertEqual(defaults.persistentDomain(forName: suite)?.count, 1)
  }

  func testBuildComparisonNeverDowngradesOrTrustsUnknown() {
    XCTAssertTrue(HushWireExtensionUpdatePolicy.isCurrent(installedBuild: "20", bundledBuild: "20"))
    XCTAssertTrue(HushWireExtensionUpdatePolicy.isCurrent(installedBuild: "21", bundledBuild: "20"))
    XCTAssertFalse(HushWireExtensionUpdatePolicy.isCurrent(installedBuild: "9", bundledBuild: "20"))
    XCTAssertFalse(
      HushWireExtensionUpdatePolicy.isCurrent(installedBuild: "18", bundledBuild: "20"))
    XCTAssertFalse(HushWireExtensionUpdatePolicy.isCurrent(installedBuild: nil, bundledBuild: "20"))
    XCTAssertFalse(HushWireExtensionUpdatePolicy.isCurrent(installedBuild: "20", bundledBuild: nil))
  }

  func testMultipleProfilesRetainIndependentConsents() throws {
    let suite = "hushwire.test.multi-consent.\(UUID().uuidString)"
    let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let policy = try HushWireNetworkPolicy(routePolicy: .fullTunnel, dnsServers: ["1.1.1.1"])
    let digestA = HushWireConnectionConsent.fingerprint(
      configuration: Data("profile-a".utf8), policy: policy)
    let digestB = HushWireConnectionConsent.fingerprint(
      configuration: Data("profile-b".utf8), policy: policy)
    HushWireConnectionConsent.recordApproval(digestA, in: defaults)
    HushWireConnectionConsent.recordApproval(digestB, in: defaults)
    XCTAssertTrue(HushWireConnectionConsent.isApproved(digestA, in: defaults))
    XCTAssertTrue(HushWireConnectionConsent.isApproved(digestB, in: defaults))
  }

  func testAutomaticUpdateRequiresKnownDisconnectedIdleState() {
    XCTAssertTrue(
      HushWireExtensionUpdatePolicy.shouldAutomaticallyUpdate(
        needsUpdate: true,
        vpnStateKnown: true, disconnected: true, busy: false, attempted: false))
    for variant in 0..<5 {
      XCTAssertFalse(
        HushWireExtensionUpdatePolicy.shouldAutomaticallyUpdate(
          needsUpdate: variant != 0,
          vpnStateKnown: variant != 1, disconnected: variant != 2,
          busy: variant == 3, attempted: variant == 4))
    }
  }
}

@main
enum ClientPolicyTestRunner {
  static func main() {
    let suite = HushWireClientPolicyTests.defaultTestSuite
    suite.run()
    guard let result = suite.testRun, result.executionCount == 6, result.hasSucceeded else {
      exit(1)
    }
  }
}
